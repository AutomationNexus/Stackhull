/* The dry-run report on System -> Migration: what the operator reviews before Apply. Every
   section below reads data the dry-run already stores (migrate/dryrun.py); nothing here is computed anew. */
import type { ReactNode } from 'react'
import type { Schemas } from '../../api/client'
import { Panel } from '../../components/ui/Panel'
import { Table, type Column } from '../../components/ui/Table'
import { bytes, seconds } from './format'

type Report = Schemas['DryRunReportOut']
type Row = Record<string, unknown>

const text = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '')
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : [])
const rows = (v: unknown): Row[] => (Array.isArray(v) ? v.filter((x): x is Row => !!x && typeof x === 'object') : [])
const num = (v: unknown) => (typeof v === 'number' ? v : 0)

const PLAN: Column<Row>[] = [
  { key: 'app_id', label: 'App', render: (a) => text(a.app_id) },
  { key: 'v1_container', label: 'v1 container', render: (a) => text(a.v1_container) },
  { key: 'image', label: 'Image', render: (a) => <code>{text(a.image)}</code> },
]
const ROUTERS: Column<Row>[] = [
  { key: 'router', label: 'v1 router', render: (r) => text(r.router) },
  { key: 'host', label: 'Host', render: (r) => (r.host ? <code>{text(r.host)}</code> : '') },
  { key: 'app', label: 'App', render: (r) => text(r.app) || text(r.container) },
  {
    key: 'result', label: 'Result',
    render: (r) => (r.mappable ? (r.host_changed ? 'mapped, the host changes' : 'mapped') : `not mapped: ${text(r.reason)}`),
  },
]
const CLASS: Record<string, string> = { takeover: 'taken over', remove: 'removed', untouched: 'left untouched' }
const LINKS: Column<Row>[] = [
  { key: 'app', label: 'In', render: (l) => text(l.app) },
  { key: 'name', label: 'v1 entry', render: (l) => `${text(l.name)}${l.kind ? ` (${text(l.kind).replace(/_/g, ' ')})` : ''}` },
  { key: 'host', label: 'Points at', render: (l) => (l.host ? <code>{`${text(l.host)}${l.port ? `:${text(l.port)}` : ''}`}</code> : '') },
  {
    key: 'class', label: 'Migration',
    render: (l) => `${CLASS[text(l.class)] ?? text(l.class)}${l.class === 'takeover' && l.rename ? `, renamed ${text(l.rename)}` : ''}`,
  },
]
const OWNERS: Column<Row>[] = [
  { key: 'label', label: 'Tree', render: (r) => text(r.label) },
  { key: 'root', label: 'Path', render: (r) => <code>{text(r.root)}</code> },
  { key: 'wrong', label: 'Entries changing owner', num: true, render: (r) => `${num(r.wrong)} of ${num(r.entries)}${r.truncated ? ' (at least)' : ''}` },
  { key: 'wrong_bytes', label: 'Size', num: true, render: (r) => bytes(num(r.wrong_bytes)) },
  {
    key: 'owners', label: 'Owners now',
    render: (r) => Object.entries((r.owners as Record<string, number> | undefined) ?? {}).sort().map(([k, v]) => `${k}=${v}`).join(', '),
  },
]
const DOWNTIME: Column<Row>[] = [
  { key: 'app', label: 'App', render: (a) => text(a.app) },
  { key: 'stop_s', label: 'Stop', num: true, render: (a) => seconds(num(a.stop_s)) },
  { key: 'chown_s', label: 'Ownership', num: true, render: (a) => seconds(num(a.chown_s)) },
  { key: 'health_timeout_s', label: 'Start and health, up to', num: true, render: (a) => `${seconds(num(a.health_timeout_s))}${a.assumed_health ? ' (assumed)' : ''}` },
]

/** One part of the report, named for its region; a section whose collector failed says so instead. */
function Part({ title, count, section, children }: { title: string; count?: number; section?: Row; children: ReactNode }) {
  return (
    <section aria-label={title} className="mig-part">
      <h3>{count === undefined ? title : `${title} (${count})`}</h3>
      {section?.status === 'error'
        ? <p role="status" data-tone="warn">{`Not collected: the dry-run's ${text(section.name)} section failed (${text(section.error)}).`}</p>
        : children}
    </section>
  )
}

function Removals({ report, section }: { report: Report; section?: Row }) {
  const removals = (report.plan.removals ?? {}) as Row
  const containers = rows(removals.containers)
  const units = list(removals.units)
  const data = (section?.data ?? {}) as Row
  const orphans = list(data.orphan_config_dirs)
  const left = list(data.left_behind)
  return (
    <Part title="Removals" count={containers.length} section={section}>
      <p>Stopped and removed; their directories are kept.</p>
      <ul className="mig-paths">
        {containers.length === 0 && <li>No container is removed.</li>}
        {containers.map((c) => (
          <li key={text(c.container)}>{`${text(c.container)} (${text(c.kind).replace(/_/g, ' ')}): kept ${list(c.kept_dirs).join(', ') || 'no directories'}`}</li>
        ))}
      </ul>
      <p>{`v1 units: ${units.join(', ') || 'none'}`}</p>
      {orphans.length > 0 && <p>{`Config directories no container uses (never deleted): ${orphans.join(', ')}`}</p>}
      {left.length > 0 && <p>{`Left behind (kept): ${left.join(', ')}`}</p>}
    </Part>
  )
}

function Takeovers({ section }: { section?: Row }) {
  const links = rows((section?.data as Row | undefined)?.links)
  const count = (c: string) => links.filter((l) => l.class === c).length
  return (
    <Part title="Takeovers" count={count('takeover')} section={section}>
      <p>{`${count('takeover')} taken over, ${count('remove')} removed, ${count('untouched')} left untouched.`}</p>
      <Table columns={LINKS} rows={links} rowKey={(l, i) => `${text(l.app)}-${text(l.kind)}-${text(l.name)}-${i}`} empty="No v1 links found" />
    </Part>
  )
}

function Ownership({ section }: { section?: Row }) {
  const data = (section?.data ?? {}) as Row
  const roots = rows(data.roots)
  const total = roots.reduce((n, r) => n + num(r.wrong), 0)
  return (
    <Part title="Ownership" section={section}>
      <p>{`${total} entries change owner to 911:911${data.truncated ? ' at least (a scan stopped at its time budget)' : ''}.`}</p>
      <Table columns={OWNERS} rows={roots} rowKey={(r) => `${text(r.label)}-${text(r.root)}`} empty="Nothing was scanned" />
    </Part>
  )
}

function Downtime({ section }: { section?: Row }) {
  const data = (section?.data ?? {}) as Row
  return (
    <Part title="Downtime estimate" section={section}>
      <p>{`At most about ${seconds(num(data.total_s))} in total, one app at a time; the edge swap takes about ${seconds(num(data.edge_swap_s))}. These are estimates.`}</p>
      <Table columns={DOWNTIME} rows={rows(data.apps)} rowKey={(a) => text(a.app)} empty="No app is cut over" />
    </Part>
  )
}

/** The newest dry-run report: blockers, warnings, the mapping, removals, takeovers, ownership and downtime. */
export function ReportView({ report, stale, used = false }: { report: Report; stale: boolean; used?: boolean }) {
  const sections = report.sections as Row[]
  const sec = (n: number) => sections.find((s) => s.n === n)
  const warnings = sections.flatMap((s) => list(s.warnings).map((w) => `${text(s.name)}: ${w}`))
  const apps = rows(report.plan.apps)
  const edge = sec(5)
  return (
    <Panel title="Dry-run report">
      <p className="mig-age">
        {`Generated ${new Date(report.generated_at).toLocaleString()}`}
        {stale && <strong role="status" data-tone="warn"> (older than 1 hour: run the dry-run again)</strong>}
        {used && !stale && <strong role="status" data-tone="warn"> (used by the earlier run: run the dry-run again)</strong>}
      </p>
      <h3>{`Blockers (${report.blockers.length})`}</h3>
      <ul className="checks">{(report.blockers as Row[]).map((b, i) => <li data-status="fail" key={`${text(b.section)}-${text(b.code)}-${i}`}>{`${text(b.message)} ${text(b.hint)}`}</li>)}</ul>
      <h3>{`Warnings (${warnings.length})`}</h3>
      <ul className="checks">{warnings.map((w) => <li data-status="warn" key={w}>{w}</li>)}</ul>
      <h3>Plan</h3>
      <Table columns={PLAN} rows={apps} rowKey={(a) => text(a.app_id)} empty="No apps in the plan" />
      <Part title="Edge mapping" section={edge}>
        <Table columns={ROUTERS} rows={rows((edge?.data as Row | undefined)?.routers)} rowKey={(r) => text(r.router)} empty="No v1 routers" />
      </Part>
      <Removals report={report} section={sec(9)} />
      <Takeovers section={sec(7)} />
      <Ownership section={sec(8)} />
      <Downtime section={sec(10)} />
    </Panel>
  )
}
