import { useState } from 'react'
import { Alert } from '../components/ui/Alert'
import { Badge, StatusDot } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { EmptyState } from '../components/ui/EmptyState'
import { Field, Input, Select, Toggle } from '../components/ui/Field'
import { KeyValue } from '../components/ui/KeyValue'
import { LogView } from '../components/ui/LogView'
import { Meter } from '../components/ui/Meter'
import { PageHeader } from '../components/ui/PageHeader'
import { Panel } from '../components/ui/Panel'
import { Skeleton } from '../components/ui/Skeleton'
import { Sparkline } from '../components/ui/Sparkline'
import { StatTile } from '../components/ui/StatTile'
import { Table, type Column, type SortDir } from '../components/ui/Table'
import { Tabs } from '../components/ui/Tabs'
import { Toast, Toasts } from '../components/ui/Toast'
import { Segmented, Toolbar } from '../components/ui/Toolbar'
import { Activity, Check, Download, HardDrive, Plus, RefreshCw, Search, Settings, Trash2, X } from '../components/ui/icons'

// Dev-only style guide (WP-51a, extended by WP-51b): the tokens and every primitive, rendered once per
// theme. App.tsx registers it under import.meta.env.DEV through a dynamic import, so production never has it.
const CPU = [12, 18, 15, 22, 19, 27, 24, 31, 22, 18, 25, 21, 17, 20]
const SWATCHES = ['bg-page', 'bg-solid', 'glass-1', 'glass-2', 'glass-3', 'accent-text', 'accent-fill', 'status-ok']
const TONES = ['ok', 'warn', 'fail', 'info', 'accent'] as const
const TABS = [{ id: 'overview', label: 'Overview' }, { id: 'settings', label: 'Settings' }, { id: 'logs', label: 'Logs' }]
const MODES = [{ value: 'routed', label: 'Routed prefix' }, { value: 'off', label: 'Off' }] as const
const FILTERS = [['all', 'All'], ['running', 'Running']] as const

type Row = { app: string; status: string; cpu: number; mem: string }
const ROWS: Row[] = [
  { app: 'sonarr', status: 'running', cpu: 2.1, mem: '312 MB' },
  { app: 'radarr', status: 'running', cpu: 1.4, mem: '288 MB' },
  { app: 'qbittorrent', status: 'stopped', cpu: 0, mem: '0 MB' },
]
const COLUMNS: Column<Row>[] = [
  { key: 'app', label: 'App', sort: true },
  { key: 'status', label: 'Status', render: (r) => <Badge tone={r.status === 'running' ? 'ok' : 'warn'} dot>{r.status}</Badge> },
  { key: 'cpu', label: 'CPU %', num: true, sort: true, render: (r) => r.cpu.toFixed(1) },
  { key: 'mem', label: 'Memory', num: true },
]

function Gallery({ theme }: { theme: 'dark' | 'light' }) {
  const [tab, setTab] = useState('overview')
  const [sort, setSort] = useState<{ key: string; dir: SortDir }>({ key: 'app', dir: 'asc' })
  const [filter, setFilter] = useState<'all' | 'running'>('all')
  const [search, setSearch] = useState('')
  const [show, setShow] = useState(true)
  const rows = [...ROWS].sort((a, b) => {
    const key = sort.key as keyof Row
    return String(a[key]).localeCompare(String(b[key]), undefined, { numeric: true }) * (sort.dir === 'asc' ? 1 : -1)
  })
  const id = (name: string) => `sg-${theme}-${name}`

  return (
    <section data-theme={theme} className="styleguide" aria-label={`${theme} theme`} style={{ padding: 'var(--sp-6)' }}>
      <div className="stack">
        <PageHeader title="Style guide" summary={`Every primitive, ${theme} theme.`}
          actions={<><Button variant="ghost" icon={<RefreshCw />}>Refresh</Button><Button variant="primary" icon={<Plus />}>Install</Button></>} />
        <ul className="stat-grid">
          <StatTile as="li" label="Apps running" value="11 / 12" meta="1 stopped"><Meter label="Apps running" value={11} max={12} /></StatTile>
          <StatTile as="li" label="Disk /srv" value="81 %"><Meter label="Disk /srv" value={81} tone="warn" /></StatTile>
          <StatTile as="li" label="CPU" value="21 %"><Sparkline data={CPU} /></StatTile>
        </ul>
        <Tabs label="App sections" tabs={TABS} value={tab} onChange={setTab} />
        <div className="split">
          <Panel title="Connections" actions={<Badge tone="info">3</Badge>}>
            <Table caption="Live connections" columns={COLUMNS} rows={rows} sort={sort}
              onSort={(key, dir) => setSort({ key, dir })} rowKey={(r) => r.app} />
          </Panel>
          <Panel title="Loading block" loading><p>Replaced by the skeleton.</p></Panel>
        </div>
        <Panel title="Buttons, badges, dots">
          <div className="actions row" style={{ marginTop: 0 }}>
            <Button variant="primary">Install</Button>
            <Button icon={<Check />}>Restart</Button>
            <Button variant="danger" icon={<Trash2 />}>Remove</Button>
            <Button variant="ghost">Cancel</Button>
            <Button size="sm">Small</Button>
            <Button disabled>Disabled</Button>
            <Button busy>Working</Button>
            <Button icon={<X />} aria-label="Close" />
          </div>
          <p className="actions row">{TONES.map((t) => <Badge key={t} tone={t} dot>{t}</Badge>)}<Badge>neutral</Badge></p>
          <p className="muted"><StatusDot tone="warn" label="Degraded" /> Degraded</p>
        </Panel>
        <Panel title="Alerts">
          <Alert tone="ok">Restart of sonarr finished. 11 of 12 apps running.</Alert>
          <Alert tone="warn" label="Tunnel">The last probe answered 6 minutes late; verification runs on schedule.</Alert>
          <Alert tone="info">A new app image is available; nothing changes until you install it.</Alert>
          <Alert tone="neutral">This host has no external routes configured.</Alert>
          <Alert tone="fail">The backup job failed before the archive was written.</Alert>
        </Panel>
        <Panel title="Forms">
          <Field label="Config root" id={id('root')} help="Where app data lives."><Input defaultValue="/srv/cs" /></Field>
          <Field label="Subnet" id={id('subnet')} error="10.89.0.0/33 is not a valid prefix."><Input defaultValue="10.89.0.0/33" /></Field>
          <Field label="IPv6 mode" id={id('v6')} help="How containers get an IPv6 address."><Select options={MODES} defaultValue="routed" /></Field>
          <Toggle label="Auto-update" defaultChecked />
          <Toggle label="Shell access (disabled)" disabled />
        </Panel>
        <Panel title="Toolbar, key-value, empty, skeleton">
          <Toolbar label="Filters">
            <Input aria-label="Search apps" placeholder="Search apps" value={search} onChange={(e) => setSearch(e.target.value)} />
            <Segmented label="Show" value={filter} options={FILTERS} onChange={setFilter} />
            <span className="spacer" />
            <Button icon={<Search />}>Search</Button>
          </Toolbar>
          <KeyValue label="Details" items={[
            { term: 'Image', value: 'registry.example.com/sonarr:4.0.10' },
            { term: 'Address', value: '10.89.0.12, 2001:db8:89::12' },
            { term: 'Ports', value: '8989/tcp' },
          ]} />
          <EmptyState title="No backups yet" action={<Button variant="primary">Run a backup</Button>}>
            Run one now or wait for the nightly set.
          </EmptyState>
          <Skeleton lines={2} width="70%" />
        </Panel>
        <div className="split">
          <Panel title="Empty table"><Table columns={COLUMNS} rows={[]} empty="No connections" /></Panel>
          <Panel title="Icons">
            <p className="actions row" style={{ marginTop: 0 }}>
              <Activity /><HardDrive /><Settings /><Download /><Check /><Search /><RefreshCw /><Trash2 /><X />
            </p>
          </Panel>
        </div>
        <Panel title="Log view and toast">
          <LogView label="Log of sonarr" lines={[
            { text: '[info] Sonarr started on port 8989' },
            { text: '[warn] indexer prowlarr timed out', stream: 'stderr', meta: 'retrying' },
          ]} />
          <Toasts>
            <Toast tone="ok" onDismiss={() => setShow(false)}>Restart of sonarr finished.</Toast>
            <Toast tone="fail">The port 8080 is already taken.</Toast>
          </Toasts>
          {!show && <p className="muted">Toast dismissed.</p>}
        </Panel>
        <Panel title="Tokens">
          <p className="actions row" style={{ marginTop: 0 }}>
            {SWATCHES.map((s) => (
              <span key={s} title={`--${s}`} style={{ width: 56, height: 20, borderRadius: 'var(--r-sm)', border: '1px solid var(--edge)', background: `var(--${s})` }} />
            ))}
          </p>
          <p className="muted" style={{ fontSize: 'var(--fs-xs)' }}>11 / 12 / 13 base / 14 / 16 / 20 px, 4 px grid, 8 / 10 / 12 radii.</p>
        </Panel>
      </div>
    </section>
  )
}

export default function StyleGuide() {
  return (
    <main className="stack" style={{ gap: 'var(--sp-6)' }}>
      <Gallery theme="dark" />
      <Gallery theme="light" />
    </main>
  )
}
