/* Host figures: metres and sparklines from the page's one poller, then the system facts from
   the shell's `useSystemInfo`. A host the sampler cannot read is a status line, not a row of zeroes. */
import type { SystemInfoState } from '../../hooks/useSystemInfo'
import type { HostStatsState } from '../../hooks/useHostStats'
import { KeyValue } from '../../components/ui/KeyValue'
import { Meter } from '../../components/ui/Meter'
import { Panel } from '../../components/ui/Panel'
import { Sparkline } from '../../components/ui/Sparkline'
import { StatTile } from '../../components/ui/StatTile'
import { bytes, pct } from './format'

const diskTone = (percent: number) => (percent >= 90 ? 'fail' : percent >= 80 ? 'warn' : undefined)

export function HostPanel({ stats, info }: { stats: HostStatsState; info: SystemInfoState }) {
  const data = stats.data
  const h = data?.host
  const waited = data?.age_seconds != null ? `sampled ${Math.round(data.age_seconds)} s ago` : undefined
  return (
    <Panel title="Host" actions={waited == null ? undefined : <span className="muted">{waited}</span>}
      loading={!data && !stats.error}>
      {stats.error && <p role="alert">{stats.error}</p>}
      {h && !h.available && (
        <p role="status" data-tone="warn">
          Host figures are not available: this manager is not running on Linux, or /proc cannot be read.
        </p>
      )}
      {h?.available && (
        <ul className="stat-grid">
          <StatTile as="li" label="CPU" value={pct(h.cpu_percent)}
            meta={h.cpu_count == null ? undefined : `${h.cpu_count} cores`}>
            <Meter label="CPU use" value={h.cpu_percent ?? 0} text={pct(h.cpu_percent)} />
            <Sparkline data={stats.history.cpu} />
          </StatTile>
          {h.memory && (
            <StatTile as="li" label="Memory" value={pct(h.memory.percent)}
              meta={`${bytes(h.memory.used)} of ${bytes(h.memory.total)}`}>
              <Meter label="Memory use" value={h.memory.percent} text={pct(h.memory.percent)} />
              <Sparkline data={stats.history.memory} />
            </StatTile>
          )}
          {h.disks.map((d) => (
            <StatTile as="li" key={d.name} label={`Disk ${d.name}`} value={pct(d.percent)}
              meta={`${bytes(d.used)} of ${bytes(d.total)} · ${d.path}`}>
              <Meter label={`Disk ${d.name}`} value={d.percent} text={pct(d.percent)} tone={diskTone(d.percent)} />
              <Sparkline data={stats.history.disks[d.name] ?? []} />
            </StatTile>
          ))}
        </ul>
      )}
      <h3>System</h3>
      <KeyValue label="System facts" items={facts(info)} />
    </Panel>
  )
}

/** Version, state dir, network and listeners: the four facts an operator quotes in a bug report. */
function facts(info: SystemInfoState): { term: string; value: string }[] {
  const i = info.data
  if (!i) return [{ term: 'Version', value: info.error ?? '—' }]
  const bridge = i.listeners.bridge
  return [
    { term: 'Version', value: i.version },
    { term: 'State directory', value: i.state_dir },
    { term: 'Network', value: i.network.exists ? i.network.name : `${i.network.name} (missing)` },
    {
      term: 'Listeners',
      value: `${i.listeners.loopback}${bridge ? `, ${bridge}${i.listeners.bridge_up ? '' : ' (down)'}` : ''}`,
    },
  ]
}
