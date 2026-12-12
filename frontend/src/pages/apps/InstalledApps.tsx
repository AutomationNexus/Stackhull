/* The installed-apps page: the top-level "Apps" nav entry. One section per stack that
   has an installed app, in stack order, each with its roll-up and "Add apps…"; built-in and custom apps follow in
   "Other". A group the stack list does not know (or a failed `/api/stacks` read) is titled by its id, so the page
   never blanks. A name filter, and per-app name, status, quick-open link, detail link and "Remove…" (the same
   RemoveDialog preview as the app page). The store stays where it is, reached by "Add app". Start, stop and
   restart stay on the dashboard and the detail page. */
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { ApiError, post, type Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'
import { AppIcon } from '../../components/AppIcon'
import { JobView } from '../../components/JobView'
import { RemoveDialog } from '../../components/RemoveDialog'
import { StackInstallDialog } from '../../components/StackInstallDialog'
import { StackPlanBanner } from '../../components/StackPlanBanner'
import { StackRollup } from '../../components/StackRollup'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Input } from '../../components/ui/Field'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { Toolbar } from '../../components/ui/Toolbar'
import { useStackPlan } from '../../components/useStackPlan'
import { tileLink, type Tile } from '../dashboard/appLink'
import { State } from '../dashboard/AppsPanel'
import { inStackOrder, stackTitle } from '../store/groups'
import { SwitchBanner } from './SwitchBanner'
import { PENDING } from './switchRules'

const isOther = (a: Tile) => a.group === 'builtin' || a.group === 'custom'
/** The page's reads refresh when the operator comes back to it. */
const REFRESH_ON_FOCUS = { focusRefresh: true } as const

export function InstalledApps() {
  const apps = useApi<Schemas['AppList']>('/api/apps?installed=true', REFRESH_ON_FOCUS)
  const switches = useApi<Schemas['SwitchList']>('/api/switches', REFRESH_ON_FOCUS)
  const stacks = useApi<Schemas['StackList']>('/api/stacks', REFRESH_ON_FOCUS)
  const plan = useStackPlan()
  const [filter, setFilter] = useState('')
  const [jobId, setJobId] = useState<number | null>(null)
  const [adding, setAdding] = useState<string | null>(null)
  const [removal, setRemoval] = useState<{ preview: Schemas['RemovePreview']; name: string } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const reloadAll = () => { apps.reload(); switches.reload(); stacks.reload() }
  const open = (switches.data?.switches ?? []).filter((s) => PENDING.includes(s.state))

  const stackList = stacks.data?.stacks
  const all = (apps.data?.apps ?? []) as Tile[]
  const needle = filter.trim().toLowerCase()
  const rows = needle ? all.filter((a) => a.name.toLowerCase().includes(needle) || a.id.toLowerCase().includes(needle)) : all
  const byStack = new Map<string, Tile[]>()
  for (const a of rows.filter((x) => !isOther(x))) byStack.set(a.group, [...(byStack.get(a.group) ?? []), a])
  const other = rows.filter(isOther)
  const adder = adding ? stackList?.find((s) => s.id === adding) : undefined

  async function askRemove(a: Tile) {
    setError(null)
    try {
      setRemoval({ preview: await post<Schemas['RemovePreview']>(`/api/apps/${a.id}/remove/preview`), name: a.name })
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Request failed')
    }
  }

  return (
    <div className="stack">
      <PageHeader title="Installed apps" summary="The apps installed on this host, by stack."
        actions={<Link to="/store" className="btn">Add app</Link>} />
      {open.map((s) => <SwitchBanner key={s.id} sw={s} link onJob={setJobId} />)}
      <StackPlanBanner state={plan} stacks={stackList} onJobEnd={reloadAll} />
      {jobId !== null && <JobView jobId={jobId} onEnd={reloadAll} />}
      {adder && (
        <StackInstallDialog key={adder.id} stack={adder} onClose={() => setAdding(null)}
          onStarted={() => { setAdding(null); plan.follow() }} onConflict={plan.follow} />
      )}
      {removal && (
        <RemoveDialog preview={removal.preview} name={removal.name} onClose={() => setRemoval(null)}
          onStarted={(id) => { setRemoval(null); setJobId(id) }} />
      )}
      <Toolbar label="Filter apps">
        <Input type="search" aria-label="Filter installed apps" placeholder="Filter installed apps" value={filter}
          onChange={(e) => setFilter(e.target.value)} />
      </Toolbar>
      {error && <p role="alert">{error}</p>}
      {(!apps.data || rows.length === 0) && (
        <Panel title="Installed apps" loading={!apps.data && !apps.error}>
          {apps.error && <p role="alert">{apps.error}</p>}
          {apps.data && all.length === 0 && <p>Nothing installed yet. <Link to="/store">Open the store</Link>.</p>}
          {all.length > 0 && rows.length === 0 && <p>No installed app matches "{filter}".</p>}
        </Panel>
      )}
      {inStackOrder(byStack, stackList).map(([id, list]) => {
        const info = stackList?.find((s) => s.id === id)
        const title = stackTitle(id, stackList)
        return (
          <Section key={id} title={title}
            action={info?.members.some((m) => !m.installed)
              ? <Button size="sm" aria-label={`Add apps… ${title}`} onClick={() => setAdding(id)}>Add apps…</Button> : null}>
            {info && <StackRollup rollup={info.rollup} />}
            <Tiles list={list} onRemove={(a) => void askRemove(a)} />
          </Section>
        )
      })}
      {other.length > 0 && <Section title="Other"><Tiles list={other} onRemove={(a) => void askRemove(a)} /></Section>}
    </div>
  )
}

function Section({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return <Panel title={title} actions={action}>{children}</Panel>
}

function Tiles({ list, onRemove }: { list: Tile[]; onRemove: (a: Tile) => void }) {
  return (
    <ul className="tiles">
      {list.map((a) => {
        const link = tileLink(a)
        return (
          <li key={a.id} className="tile">
            <AppIcon id={a.id} name={a.name} hasIcon={a.has_icon} />
            <Link to={`/apps/${a.id}`} aria-label={`${a.name} details`}>{a.name}</Link>
            <State app={a} />
            {/* the apps list already says whether any container has a pending version or digest offer */}
            {a.update_available && <Badge tone="info">Update available</Badge>}
            {a.publish_legacy && (
              // text, never colour alone: the name says which app and what is open; the detail link is the way in
              <span className="badge" data-tone="warn" role="note" aria-label={`Legacy ports open: ${a.name}`}>Legacy ports</span>
            )}
            <div className="actions row">
              {link && <a href={link} target="_blank" rel="noreferrer">{`Open ${a.name}`}</a>}
              {a.group !== 'builtin' && (
                <Button size="sm" variant="danger" aria-label={`Remove… ${a.name}`} onClick={() => onRemove(a)}>Remove…</Button>
              )}
            </div>
          </li>
        )
      })}
    </ul>
  )
}
