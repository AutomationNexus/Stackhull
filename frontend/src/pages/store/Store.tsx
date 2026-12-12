/* The app store: one Panel per stack, each an app grid of cards.
   The stacks (title, blurb, order) come from `/api/stacks`; a card's stack is its manifest group, and a group
   the stack list does not know (or a failed read) shows under its id, so the store never blanks.
   A filter Toolbar holds the search field, a stack picker, the result count and a Clear filters button
   that only appears while a filter is active; filtering is client-side. A stack whose cards all miss
   the filters is hidden (the `custom` group keeps its "Custom app" entry). No polling while idle: the
   lists reload after a job ends or a definition is deleted, and the stack plan is re-read only while it is
   live. One app installs through InstallDialog (the card's Install is a secondary button, the accent belongs
   to the dialog's confirm); "Install stack…" opens the stack's checklist, and `?stack=<id>` (the command
   palette) opens it once on arrival. */
import { useEffect, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api, ApiError, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { AppIcon } from '../../components/AppIcon'
import { InstallDialog } from '../../components/InstallDialog'
import { JobView } from '../../components/JobView'
import { StackInstallDialog } from '../../components/StackInstallDialog'
import { StackPlanBanner } from '../../components/StackPlanBanner'
import { useModal } from '../../components/useModal'
import { useStackPlan } from '../../components/useStackPlan'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { EmptyState } from '../../components/ui/EmptyState'
import { Input, Select } from '../../components/ui/Field'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { Toolbar } from '../../components/ui/Toolbar'
import { SwitchDialog } from '../apps/SwitchDialog'
import { dualWarning, groupApps, inStackOrder, matches, memberships, onlyOneNote, stackTitle, type Membership } from './groups'

type Preview = Schemas['InstallPreview']

/** "1 app" / "3 apps". */
const appsWord = (n: number) => `${n} ${n === 1 ? 'app' : 'apps'}`

export function Store() {
  const apps = useApi<Schemas['AppList']>('/api/apps?installed=false')
  const custom = useApi<Schemas['CustomAppOut'][]>('/api/custom-apps')
  const switchGroups = useApi<Schemas['SwitchGroupList']>('/api/switch-groups')
  const stacks = useApi<Schemas['StackList']>('/api/stacks')
  const plan = useStackPlan()
  const [params, setParams] = useSearchParams()
  const [installing, setInstalling] = useState<string | null>(null)
  const [handled, setHandled] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [group, setGroup] = useState('')
  const [doomed, setDoomed] = useState<string | null>(null)
  const [preview, setPreview] = useState<Preview | null>(null)
  const [switching, setSwitching] = useState<{ to: string; from: string; name: string } | null>(null)
  const [jobId, setJobId] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)

  const stackList = stacks.data?.stacks
  const wanted = params.get('stack')
  // `?stack=<id>` opens that stack's dialog once; the effect below clears the param (a navigation, not state)
  if (wanted && (stacks.data || stacks.error) && handled !== wanted) {
    setHandled(wanted)
    setInstalling(wanted)
  } else if (!wanted && handled) {
    setHandled(null)
  }
  useEffect(() => {
    if (!wanted || !(stacks.data || stacks.error)) return
    setParams((p) => { p.delete('stack'); return p }, { replace: true })
  }, [wanted, stacks.data, stacks.error, setParams])
  const stack = installing ? stackList?.find((s) => s.id === installing) : undefined
  const reloadAll = () => { apps.reload(); custom.reload(); switchGroups.reload(); stacks.reload() }

  const grouped = groupApps(apps.data?.apps)
  const customAll = custom.data ?? []
  // The count waits for both reads; a failed custom-apps read counts as none, like the empty state does.
  const loaded = Boolean(apps.data) && Boolean(custom.data ?? custom.error)
  const filtersActive = query.trim() !== '' || group !== ''
  const showCustom = group === '' || group === 'custom'
  const groups = inStackOrder(grouped, stackList)
    .filter(([g]) => group === '' || g === group)
    .map(([g, list]) => [g, list.filter((a) => matches(query, a.id, a.name))] as const)
    .filter(([, list]) => list.length > 0)
  const mine = showCustom ? customAll.filter((c) => matches(query, c.id, c.slug)) : []
  const total = [...grouped.values()].reduce((n, list) => n + list.length, 0) + customAll.length
  const shown = groups.reduce((n, [, list]) => n + list.length, 0) + mine.length
  const count = loaded ? (filtersActive ? `${shown} of ${appsWord(total)}` : appsWord(total)) : null
  const groupOptions = [
    { value: '', label: 'All stacks' },
    ...inStackOrder(grouped, stackList).map(([g]) => ({ value: g, label: stackTitle(g, stackList) })),
    { value: 'custom', label: 'Custom' },
  ]
  const chosen = apps.data?.apps.find((a) => a.id === preview?.app)
  const member = memberships(switchGroups.data?.groups, apps.data?.apps)
  const dual = (switchGroups.data?.groups ?? []).filter((g) => g.exclusive && g.installed.length > 1)
  const nothing = filtersActive && loaded && groups.length === 0 && mine.length === 0

  function clearFilters() {
    setQuery('')
    setGroup('')
  }

  async function ask(id: string) {
    setError(null)
    try {
      setPreview(await post<Preview>(`/api/apps/${id}/install/preview`))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Request failed')
    }
  }

  return (
    <div className="stack store">
      <PageHeader title="Store" summary="Every app this panel can install, grouped into stacks; search by name or pick a stack." />
      <Toolbar label="Store filters">
        <Input type="search" aria-label="Search apps" placeholder="Search apps" value={query}
          onChange={(e) => setQuery(e.target.value)} />
        <Select aria-label="Filter by stack" value={group} options={groupOptions}
          onChange={(e) => setGroup(e.target.value)} />
        <span className="spacer" />
        {count && <span className="muted store-count" aria-live="polite">{count}</span>}
        {filtersActive && <Button size="sm" onClick={clearFilters}>Clear filters</Button>}
      </Toolbar>
      {error && <p role="alert">{error}</p>}
      {apps.error && <p role="alert">{apps.error}</p>}
      {custom.error && <p role="alert">{custom.error}</p>}
      {preview && (
        <InstallDialog preview={preview} name={chosen?.name ?? preview.app} hasIcon={chosen?.has_icon}
          onClose={() => setPreview(null)} onStarted={(id) => { setPreview(null); setJobId(id) }} />
      )}
      {switching && (
        <SwitchDialog to={switching.to} from={switching.from} toName={switching.name} onClose={() => setSwitching(null)}
          onStarted={(id) => { setSwitching(null); setJobId(id) }} />
      )}
      {stack && (
        <StackInstallDialog key={stack.id} stack={stack} onClose={() => setInstalling(null)}
          onStarted={() => { setInstalling(null); plan.follow() }} onConflict={plan.follow} />
      )}
      {dual.map((g) => <p key={g.group} role="note">{dualWarning(g)}</p>)}
      {jobId !== null && <JobView jobId={jobId} onEnd={reloadAll} />}
      <StackPlanBanner state={plan} stacks={stackList} onJobEnd={reloadAll} />
      {doomed && (
        <DeleteDialog id={doomed} onClose={() => setDoomed(null)} onDeleted={() => { setDoomed(null); custom.reload() }} />
      )}
      {nothing && (
        <EmptyState title="No app matches" action={<Button onClick={clearFilters}>Clear filters</Button>}>
          {query.trim() ? `Nothing in the store matches "${query.trim()}".` : 'No app in this stack.'}
        </EmptyState>
      )}

      {!apps.data && !apps.error && <Panel title="Apps" loading>{null}</Panel>}
      {groups.map(([g, list]) => {
        const info = stackList?.find((x) => x.id === g)
        return (
          <StackPanel key={g} title={stackTitle(g, stackList)} blurb={info?.blurb} count={list.length}
            onInstallStack={info?.members.some((m) => !m.installed) ? () => setInstalling(g) : undefined}>
            {list.map((a) => (
              <Card key={a.id} icon={<AppIcon id={a.id} name={a.name} hasIcon={a.has_icon} />} name={a.name}
                installed={a.installed} badges={<Badges a={a} />} note={a.install_note}>
                {!a.installed && !member.get(a.id)?.holder && (
                  <Button size="sm" onClick={() => void ask(a.id)}>{`Install ${a.name}`}</Button>
                )}
                {!a.installed && <Held m={member.get(a.id)} id={a.id} name={a.name} onSwitch={(from) => setSwitching({ to: a.id, from, name: a.name })} />}
              </Card>
            ))}
          </StackPanel>
        )
      })}

      {showCustom && (
        <Panel title="Custom apps" loading={!custom.data && !custom.error}
          actions={(
            <span className="store-panel-actions">
              {custom.data && <Badge>{mine.length}</Badge>}
              <Link className="btn btn-sm" to="/store/custom/new">Custom app</Link>
            </span>
          )}>
          {custom.data && custom.data.length === 0 && <p className="muted">No custom app yet: define one from any image.</p>}
          {mine.length > 0 && (
            <ul className="tiles store-grid">
              {mine.map((c) => (
                <Card key={c.id} icon={<AppIcon id={c.id} name={c.slug} />} name={c.id} installed={c.installed}>
                  {!c.installed && <Button size="sm" onClick={() => void ask(c.id)}>{`Install ${c.id}`}</Button>}
                  <Link className="btn btn-sm" to={`/store/custom/${c.id}`}>{`Edit ${c.id}`}</Link>
                  <Button size="sm" variant="danger" onClick={() => setDoomed(c.id)}>{`Delete ${c.id}`}</Button>
                </Card>
              ))}
            </ul>
          )}
        </Panel>
      )}
    </div>
  )
}

/** One stack's panel: its blurb, the app cards and, while some member is not installed, "Install stack…". */
function StackPanel({ title, blurb, count, onInstallStack, children }: {
  title: string
  blurb?: string
  count: number
  onInstallStack?: () => void
  children: ReactNode
}) {
  return (
    <Panel title={title}
      actions={(
        <span className="store-panel-actions">
          <Badge>{count}</Badge>
          {onInstallStack && <Button size="sm" aria-label={`Install stack… ${title}`} onClick={onInstallStack}>Install stack…</Button>}
        </span>
      )}>
      {blurb && <p className="muted stack-blurb">{blurb}</p>}
      <ul className="tiles store-grid">{children}</ul>
    </Panel>
  )
}

/** The group badge of a switch-group member and, while another member is installed, why Install is off and a Switch. */
function Held({ m, id, name, onSwitch }: { m: Membership | undefined; id: string; name: string; onSwitch: (from: string) => void }) {
  if (!m) return null
  return (
    <>
      <Badge tone="info">{`${m.group.title} group`}</Badge>
      {m.holder && (
        <>
          <Button size="sm" disabled aria-label={`Install ${name}`}>{`Install ${name}`}</Button>
          <p className="muted" role="note">
            {onlyOneNote(m.group.title, m.holder)}
          </p>
          {m.note && (
            <p className="muted" role="note">
              {m.note} <Link to={`/apps/${id}`}>{`Open ${id}`}</Link>
            </p>
          )}
          {m.canSwitch && <Button size="sm" onClick={() => onSwitch(m.holder as string)}>{`Switch to ${name}`}</Button>}
        </>
      )}
    </>
  )
}

const CAP_LABEL: Record<string, string> = { gpu: 'GPU', vpn: 'VPN', certs: 'certs' }

/** The host features an app needs and, before it is installed, whether it still needs a domain (Phase 5). */
function Badges({ a }: { a: Schemas['AppSummary'] }) {
  return (
    <>
      {a.capabilities.map((c) => <Badge key={c} tone="info">{CAP_LABEL[c] ?? c}</Badge>)}
      {a.needs_domain && !a.installed && <Badge tone="warn">needs a domain</Badge>}
    </>
  )
}

/** One app card: icon, name, its badges, the install-cost note when the manifest has one, and the actions. */
function Card({ icon, name, installed, badges, note, children }: {
  icon: ReactNode
  name: string
  installed: boolean
  badges?: ReactNode
  note?: string | null
  children: ReactNode
}) {
  return (
    <li className="tile store-card">
      <div className="store-card-head">
        <div className="store-card-id">
          {icon}
          <strong>{name}</strong>
        </div>
        <div className="store-card-badges">
          {installed && <Badge tone="ok">installed</Badge>}
          {badges}
        </div>
      </div>
      {note && <p className="muted">{note}</p>}
      <div className="actions row">{children}</div>
    </li>
  )
}

/** Delete a stored definition; a 409 (installed, or a job still running) shows the API's reason as it is. */
function DeleteDialog({ id, onClose, onDeleted }: { id: string; onClose: () => void; onDeleted: () => void }) {
  const ref = useModal()
  const { error, run } = useAction()
  return (
    <dialog ref={ref} aria-label="Delete custom app" onCancel={onClose}>
      <h2>{`Delete ${id}`}</h2>
      <p>The definition and its secret values are deleted. The app's config folder is kept.</p>
      {error && <p role="alert">{error}</p>}
      <div className="actions">
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="danger"
          onClick={() => void run(async () => { await api(`/api/custom-apps/${id}`, { method: 'DELETE' }); onDeleted() })}>
          Confirm delete
        </Button>
      </div>
    </dialog>
  )
}
