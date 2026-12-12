/* The counter row: one StatTile per question an operator asks on arrival. Each tile's label is
   its link to the page that answers it. Counts come from the app records, never from Docker's
   reachability: an `/api/apps` failure reads as unavailable, never as "0 apps". */
import { Link } from 'react-router'
import type { Schemas } from '../../api/client'
import { Badge } from '../../components/ui/Badge'
import { countsAsAvailable } from '../../components/updates/versions'
import { StatTile } from '../../components/ui/StatTile'
import type { SystemInfoState } from '../../hooks/useSystemInfo'
import { certLevel, soonest } from './cert'
import type { Query } from './query'

const TONE = { ok: 'ok', warn: 'warn', bad: 'fail' } as const

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

export function Counters({ apps, updates, certs, info }: {
  apps: Query<Schemas['AppList']>
  updates: Query<Schemas['UpdateOut'][]>
  certs: Query<Schemas['CertOut'][]>
  info: SystemInfoState
}) {
  const list = apps.data?.apps ?? []
  const running = list.filter((a) => a.state === 'running').length
  const stopped = list.filter((a) => a.state === 'stopped').length
  // `absent` on an installed app: it should be there, but no container exists.
  const missing = list.filter((a) => a.installed && a.state === 'absent').length
  // `partial` is the API's word for "some containers are up"; a running app can also carry an unhealthy container.
  const unhealthy = list.filter((a) => a.state === 'partial' || (a.state === 'running' && a.unhealthy)).length

  // The attention item's own scope: an announcing profile with a move that was not rolled back, rolled up by app.
  const pending = new Set((updates.data ?? []).filter(countsAsAvailable).map((r) => r.app)).size
  const checked = new Set((updates.data ?? []).map((r) => r.app)).size

  const cert = soonest(certs.data)
  const expires = cert
    ? cert.days_left === null ? 'No expiry known' : `${plural(cert.days_left, 'day')} left`
    : certs.error ? '—' : 'No certificate'

  return (
    <ul className="stat-grid counters">
      <StatTile as="li" label={<Link to="/apps">Apps</Link>}
        value={apps.error ? '—' : `${running} running`}
        meta={apps.error ? 'state unavailable' : `${stopped} stopped · ${unhealthy} unhealthy${missing ? ` · ${missing} missing` : ''}`} />
      <StatTile as="li" label={<Link to="/settings/updates">Updates</Link>}
        value={updates.error ? '—' : `${pending} available`}
        meta={updates.error ? 'check unavailable' : `${plural(checked, 'app')} checked`} />
      <StatTile as="li" label={<Link to="/settings/domain">Certificate</Link>}
        value={expires}
        meta={cert ? cert.name : certs.error ? certs.error : 'none issued yet'}>
        {cert && <Badge tone={TONE[certLevel(cert)]} dot>{cert.status}</Badge>}
      </StatTile>
      <StatTile as="li" label={<Link to="/jobs">Jobs</Link>}
        value={info.data ? `${info.data.jobs_running} running` : '—'}
        meta={info.data ? `${info.data.jobs_interrupted} interrupted` : info.error ?? 'waiting for figures'} />
    </ul>
  )
}
