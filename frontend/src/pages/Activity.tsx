import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router'
import { ApiError, api, type Schemas } from '../api/client'
import { Button } from '../components/ui/Button'
import { Toggle } from '../components/ui/Field'
import { PageHeader } from '../components/ui/PageHeader'
import { Panel } from '../components/ui/Panel'
import { Table, type Column } from '../components/ui/Table'
import { Toolbar } from '../components/ui/Toolbar'
import { when } from './dashboard/format'

type List = Schemas['ActivityList']
type Item = List['items'][number]
const FILTERS = ['actor', 'action', 'target', 'since', 'until'] as const
type Filter = (typeof FILTERS)[number]
const LIMIT = 100 // the API allows 1-200
// The default view leaves out what the scheduler does on its own; `all=1` or an `actor=` filter
// lifts that, so `actor=scheduler` still lists the scheduler's rows. The system's rows stay: self-heal, cert.issued,
// self-update and startup jobs are event-driven and matter.
const QUIET_ACTORS = ['scheduler']

// Short enough to stay whole in a 130 px filter column on a phone; the long form is the tooltip.
const HINT: Record<Filter, [short: string, full: string]> = {
  actor: ['exact', 'An exact actor name'], action: ['exact or app.*', 'An exact action, or a prefix with *'],
  target: ['exact', 'An exact target id'], since: ['ISO-8601 (UTC)', 'ISO-8601; UTC when no zone is given'],
  until: ['ISO-8601, before', 'ISO-8601; exclusive, UTC when no zone is given'],
}

// The stamp reads as the dashboard's (UTC, minutes); the exact one is the cell's tooltip and datetime.
const COLUMNS: Column<Item>[] = [
  { key: 'ts', label: 'Time', render: (i) => <time dateTime={i.ts} title={i.ts}>{when(i.ts)}</time> },
  { key: 'actor', label: 'Actor' },
  { key: 'action', label: 'Action', render: (i) => <code>{i.action}</code> },
  { key: 'target', label: 'Target', render: (i) => i.target ?? '' },
]

/** Filter name -> message, from a 422 (`detail.fields` of this route, or FastAPI's `detail.errors`). */
function fieldErrors(e: unknown): Record<string, string> {
  if (!(e instanceof ApiError) || !e.detail) return {}
  const fields = e.detail.fields as Record<string, string> | undefined
  if (fields) return fields
  const list = e.detail.errors as { loc: unknown[]; msg: string }[] | undefined
  return Object.fromEntries((list ?? []).map((x) => [String(x.loc[x.loc.length - 1]), x.msg]))
}

export function Activity() {
  const [params, setParams] = useSearchParams()
  const query = new URLSearchParams()
  for (const f of FILTERS) if (params.get(f)) query.set(f, params.get(f) as string)
  const all = params.get('all') === '1'
  const quiet = !all && !params.get('actor') // the default exclusion is in force
  if (quiet) for (const a of QUIET_ACTORS) query.append('exclude_actor', a)
  const key = query.toString()
  // The inputs follow the address: a back button, a link or a shared view sets them, while the scheduler toggle
  // (which is not a filter) leaves text that was typed but not applied alone.
  const at = (p: URLSearchParams) =>
    Object.fromEntries(FILTERS.map((f) => [f, p.get(f) ?? ''])) as Record<Filter, string>
  const address = JSON.stringify(FILTERS.map((f) => params.get(f) ?? ''))
  const [draft, setDraft] = useState<Record<Filter, string>>(() => at(params))
  const [shownAt, setShownAt] = useState(address)
  if (shownAt !== address) {
    setShownAt(address)
    setDraft(at(params))
  }
  // One result per filter set: a changed query shows "loading" until its own answer lands.
  const [res, setRes] = useState<{ key: string; items: List['items']; next: string | null; errors: Record<string, string>; failure: string | null } | null>(null)
  const cur = res?.key === key ? res : null
  const loaded = cur !== null
  const items = cur?.items ?? []
  const next = cur?.next ?? null
  const errors = cur?.errors ?? {}
  const failure = cur?.failure ?? null

  const url = (cursor?: string | null) => {
    const q = new URLSearchParams(key)
    q.set('limit', String(LIMIT))
    if (cursor) q.set('cursor', cursor)
    return `/api/activity?${q.toString()}`
  }
  const failed = (e: unknown) => {
    const fe = fieldErrors(e)
    return { errors: fe, failure: Object.keys(fe).length ? null : e instanceof ApiError ? e.message : 'Request failed' }
  }

  useEffect(() => {
    let live = true
    const q = new URLSearchParams(key)
    q.set('limit', String(LIMIT))
    api<List>(`/api/activity?${q.toString()}`)
      .then((d) => live && setRes({ key, items: d.items, next: d.next_cursor ?? null, errors: {}, failure: null }))
      .catch((e: unknown) => live && setRes({ key, items: [], next: null, ...failed(e) }))
    return () => {
      live = false
    }
  }, [key])

  // One page at a time: a second click before the answer would fetch the same cursor twice.
  const paging = useRef(false)
  const [loadingMore, setLoadingMore] = useState(false)
  const more = () => {
    if (paging.current) return
    paging.current = true
    setLoadingMore(true)
    void api<List>(url(next))
      .then((d) => setRes((r) => r && r.key === key ? { ...r, items: [...r.items, ...d.items], next: d.next_cursor ?? null } : r))
      .catch((e: unknown) => setRes((r) => r && r.key === key ? { ...r, ...failed(e) } : r))
      .finally(() => {
        paging.current = false
        setLoadingMore(false)
      })
  }

  const apply = (e: FormEvent) => {
    e.preventDefault()
    const q = new URLSearchParams()
    for (const f of FILTERS) if (draft[f].trim()) q.set(f, draft[f].trim())
    if (all) q.set('all', '1')
    setParams(q)
  }
  const showAll = (on: boolean) => {
    const q = new URLSearchParams(params)
    if (on) q.set('all', '1')
    else q.delete('all')
    setParams(q)
  }

  const shown = loaded ? `${items.length}${next ? '+' : ''} ${items.length === 1 && !next ? 'entry' : 'entries'}` : 'Loading'
  return (
    <div className="activity">
      <PageHeader title="Audit log" summary="Who did what, newest first. Filters live in the address, so a view can be shared." />
      <Toolbar label="Audit log filters">
        <form className="filters" onSubmit={apply} aria-label="Filters">
          {FILTERS.map((f) => (
            <label key={f}>{f[0].toUpperCase() + f.slice(1)}
              <input value={draft[f]} placeholder={HINT[f][0]} title={HINT[f][1]} aria-invalid={!!errors[f]}
                onChange={(e) => setDraft({ ...draft, [f]: e.target.value })} />
              {errors[f] && <span className="field-error" role="alert">{errors[f]}</span>}
            </label>
          ))}
          <Button type="submit" variant="primary">Apply</Button>
        </form>
        <Toggle label="Show scheduler entries" checked={all} onChange={(e) => showAll(e.target.checked)} />
      </Toolbar>
      {failure && <p role="alert">{failure}</p>}
      <Panel title="Log" actions={<span className="activity-count">{shown}</span>} loading={!loaded}>
        {items.length > 0
          ? <Table columns={COLUMNS} rows={items} rowKey={(i) => String(i.id)} />
          : <p className="activity-empty">{quiet ? 'No activity matches. Scheduler entries are hidden.' : 'No activity matches.'}</p>}
        {next && (
          <div className="actions">
            <Button disabled={loadingMore} busy={loadingMore} onClick={more}>Load more</Button>
          </div>
        )}
      </Panel>
    </div>
  )
}
