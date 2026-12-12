/* System → Stats (history panel): the host Meters and disks, the containers as a
   sortable Table, and the sampler's stored history as token-styled range charts. The live figures come
   from the `useHostStats` — the one `/api/system/stats` poller — so this page adds no interval of
   its own; the history panel fetches once per range and on Refresh. A host the sampler cannot read is
   a status line, never a row of zeroes. */
import { useState } from 'react'
import { Link } from 'react-router'
import type { Schemas } from '../../api/client'
import { useApi } from '../../api/useApi'
import { Button } from '../../components/ui/Button'
import { Select } from '../../components/ui/Field'
import { Meter } from '../../components/ui/Meter'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { RangeChart, type ChartPoint } from '../../components/ui/RangeChart'
import { StatTile } from '../../components/ui/StatTile'
import { Table, type Column, type SortDir } from '../../components/ui/Table'
import { Segmented } from '../../components/ui/Toolbar'
import { useHostStats } from '../../hooks/useHostStats'
import { pct } from '../dashboard/format'
import { bytes, duration } from './format'

type Row = Schemas['ContainerStats']
type Disk = Schemas['DiskOut']

const tone = (percent: number) => (percent >= 90 ? 'fail' : percent >= 80 ? 'warn' : undefined)

const DISKS: Column<Disk>[] = [
  { key: 'name', label: 'Disk' },
  { key: 'path', label: 'Path', render: (d) => <code>{d.path}</code> },
  { key: 'used', label: 'Used', num: true, render: (d) => `${bytes(d.used)} of ${bytes(d.total)}` },
  { key: 'free', label: 'Free', num: true, render: (d) => bytes(d.free) },
  {
    key: 'percent',
    label: 'Use',
    render: (d) => (
      <span className="use-cell">
        <Meter label={`${d.name} disk use`} value={d.percent} text={pct(d.percent)} tone={tone(d.percent)} />
        {pct(d.percent)}
      </span>
    ),
  },
]

/** The figure a sortable column orders by; a container with no CPU figure sorts below every figure. */
const SORT_BY: Record<string, (r: Row) => number | string> = {
  name: (r) => r.name,
  cpu: (r) => r.cpu_percent ?? -1,
  memory: (r) => r.memory_used,
  net: (r) => r.net_rx_bytes + r.net_tx_bytes,
  disk: (r) => r.block_read_bytes + r.block_write_bytes,
}

const CONTAINERS: Column<Row>[] = [
  { key: 'name', label: 'Container', sort: true, render: (c) => (c.app ? <Link to={`/apps/${c.app}`}>{c.name}</Link> : c.name) },
  { key: 'cpu', label: 'CPU', num: true, sort: true, render: (c) => pct(c.cpu_percent) },
  {
    key: 'memory', label: 'Memory', num: true, sort: true,
    render: (c) => `${bytes(c.memory_used)}${c.memory_limit ? ` of ${bytes(c.memory_limit)}` : ''}`,
  },
  { key: 'net', label: 'Network rx / tx', num: true, sort: true, render: (c) => `${bytes(c.net_rx_bytes)} / ${bytes(c.net_tx_bytes)}` },
  {
    key: 'disk', label: 'Disk read / write', num: true, sort: true,
    render: (c) => `${bytes(c.block_read_bytes)} / ${bytes(c.block_write_bytes)}`,
  },
]

/** Rows in the requested order; without a sort they stay in the sampler's order. */
function sortRows(rows: Row[], sort: { key: string; dir: SortDir } | undefined): Row[] {
  const by = sort && SORT_BY[sort.key]
  if (!sort || !by) return rows
  const sign = sort.dir === 'asc' ? 1 : -1
  return [...rows].sort((a, b) => {
    const x = by(a)
    const y = by(b)
    return sign * (typeof x === 'string' ? x.localeCompare(String(y)) : x - (y as number))
  })
}

type Range = Schemas['StatsHistory']['range']

const RANGES: readonly (readonly [Range, string])[] = [
  ['1h', '1 h'],
  ['6h', '6 h'],
  ['24h', '24 h'],
  ['7d', '7 d'],
]

/** A bucket's UTC stamp; the table keeps the seconds, the axis the minutes (and the day for 7 d). */
function stamp(at: number, detail: 'axis' | 'table', withDay = false): string {
  const iso = new Date(at * 1000).toISOString()
  if (detail === 'table') return iso.slice(0, 19).replace('T', ' ')
  return `${withDay ? `${iso.slice(5, 10)} ` : ''}${iso.slice(11, 16)} UTC`
}

/** One charted series with its heading and the same figures as a table, behind a disclosure. */
function ChartSection({ title, points, format, range, max = 100 }: {
  title: string
  points: ChartPoint[]
  format: (value: number) => string
  range: Range
  max?: number
}) {
  const columns: Column<ChartPoint>[] = [
    { key: 'at', label: 'Time (UTC)', num: true, render: (p) => stamp(p.at, 'table') },
    { key: 'value', label: title, num: true, render: (p) => (p.value == null ? '—' : format(p.value)) },
  ]
  return (
    <div className="chart-block">
      <h3>{title}</h3>
      <RangeChart points={points} label={title} format={format} max={max}
        timeLabel={(t) => stamp(t, 'axis', range === '7d')} />
      <details className="chart-data">
        <summary>View as a table</summary>
        <Table columns={columns} rows={points} rowKey={(p) => String(p.at)}
          caption={`${title} per sample bucket, UTC`} />
      </details>
    </div>
  )
}

/** One app's stored history (only kept a day, so this section never appears under 7 d). */
function AppCharts({ apps, range }: { apps: Schemas['AppHistory'][]; range: Range }) {
  const [pick, setPick] = useState('')
  const series = apps.find((a) => a.app === pick) ?? apps[0]
  const cpu = series.points.map((p) => ({ at: p.at, value: p.cpu_percent }))
  const mem = series.points.map((p) => ({ at: p.at, value: p.mem_used }))
  const peak = (points: ChartPoint[]) => Math.max(1, ...points.map((p) => p.value ?? 0))
  const cpuMax = Math.max(100, Math.ceil(peak(cpu) / 10) * 10) // a multi-core container may pass 100 %
  return (
    <div className="chart-apps">
      <h3>By app</h3>
      <p className="chart-pick">
        <Select aria-label="App history" value={series.app} options={apps.map((a) => ({ value: a.app, label: a.app }))}
          onChange={(e) => setPick(e.target.value)} />
      </p>
      <ChartSection title={`${series.app} CPU`} points={cpu} format={pct} max={cpuMax} range={range} />
      <ChartSection title={`${series.app} memory`} points={mem} format={bytes} max={peak(mem)} range={range} />
    </div>
  )
}

/** The stored 60-second history: host CPU and memory, then one app's figures on request. */
function History() {
  const [range, setRange] = useState<Range>('1h')
  const { data, error, reload } = useApi<Schemas['StatsHistory']>(`/api/system/stats/history?range=${range}`)
  const host = data?.host ?? []
  const apps = data?.apps ?? []
  return (
    <Panel
      title="History"
      loading={!data && !error}
      actions={
        <span className="history-tools">
          <Segmented label="History range" value={range} options={RANGES} onChange={setRange} />
          <Button variant="ghost" size="sm" onClick={reload}>Refresh</Button>
        </span>
      }
    >
      {error && <p role="alert">{error}</p>}
      {data && host.length === 0 && (
        <p className="muted">
          No samples yet. The sampler records one reading a minute, so the chart fills in shortly after the
          manager starts.
        </p>
      )}
      {host.length > 0 && (
        <>
          <ChartSection title="CPU use" points={host.map((p) => ({ at: p.at, value: p.cpu_percent }))}
            format={pct} range={range} />
          <ChartSection title="Memory use" points={host.map((p) => ({ at: p.at, value: p.mem_percent }))}
            format={pct} range={range} />
        </>
      )}
      {apps.length > 0 && <AppCharts apps={apps} range={range} />}
      {data?.note && <p className="muted">{data.note}</p>}
    </Panel>
  )
}

export function Stats() {
  const { data, error } = useHostStats()
  const [sort, setSort] = useState<{ key: string; dir: SortDir } | undefined>(undefined)
  const h = data?.host
  const sampled = data?.age_seconds != null ? `Sampled ${Math.round(data.age_seconds)} s ago.` : undefined
  return (
    <div className="stack system-ops">
      <PageHeader title="Stats" summary={sampled ?? 'The host and every managed container.'} />
      {error && <p role="alert">{error}</p>}
      {!data && !error && <Panel title="Host" loading>{null}</Panel>}
      {h && !h.available && (
        <p role="status" data-tone="warn">
          Host figures are not available: this manager is not running on Linux, or /proc cannot be read.
        </p>
      )}
      {h?.available && (
        <Panel title="Host">
          <ul className="stat-grid">
            <StatTile as="li" label="CPU" value={pct(h.cpu_percent)} meta={h.cpu_count ? `of ${h.cpu_count} cores` : undefined}>
              <Meter label="CPU use" value={h.cpu_percent ?? 0} text={pct(h.cpu_percent)} tone={tone(h.cpu_percent ?? 0)} />
            </StatTile>
            {h.memory && (
              <StatTile as="li" label="Memory" value={pct(h.memory.percent)} meta={`${bytes(h.memory.used)} of ${bytes(h.memory.total)}`}>
                <Meter label="Memory use" value={h.memory.percent} text={pct(h.memory.percent)} tone={tone(h.memory.percent)} />
              </StatTile>
            )}
            {h.load && <StatTile as="li" label="Load" value={`${h.load.one} / ${h.load.five} / ${h.load.fifteen}`} meta="1, 5 and 15 min" />}
            {h.uptime_seconds !== null && <StatTile as="li" label="Uptime" value={duration(h.uptime_seconds)} />}
          </ul>
          <h3>Disks</h3>
          <Table columns={DISKS} rows={h.disks} rowKey={(d) => d.name} empty="No disk root is configured." />
        </Panel>
      )}
      {data && (
        <Panel title="Containers">
          <Table
            columns={CONTAINERS}
            rows={sortRows(data.containers, sort)}
            rowKey={(c) => c.name}
            sort={sort}
            onSort={(key, dir) => setSort({ key, dir })}
            empty={data.age_seconds === null ? 'Waiting for the first sample...' : 'No managed container is running.'}
          />
        </Panel>
      )}
      <History />
    </div>
  )
}
