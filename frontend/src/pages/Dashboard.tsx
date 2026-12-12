/* The dashboard as an operations overview: counters, the host, the apps, what runs next and
   what needs the operator. The page owns the reads — one `useApi` per route, all loaded once and
   refreshed on focus — and hands each panel its own. The only interval is `useHostStats`'s
   `/api/system/stats` poll; `useSystemInfo` is the shell's poller, reused for the job counts and the facts. */
import type { Schemas } from '../api/client'
import { useApi } from '../api/useApi'
import { PageHeader } from '../components/ui/PageHeader'
import { useHostStats } from '../hooks/useHostStats'
import { useSystemInfo } from '../hooks/useSystemInfo'
import { ActivityPanel } from './dashboard/ActivityPanel'
import { AppsPanel } from './dashboard/AppsPanel'
import { AttentionPanel } from './dashboard/AttentionPanel'
import { BackupsPanel } from './dashboard/BackupsPanel'
import { ChecklistPanel } from './dashboard/ChecklistPanel'
import { Counters } from './dashboard/Counters'
import { ForwardsPanel } from './dashboard/ForwardsPanel'
import { HostPanel } from './dashboard/HostPanel'
import { SchedulesPanel } from './dashboard/SchedulesPanel'

const ACTIVITY_LIMIT = 10
/** Every read on this page refreshes when the operator comes back to it. */
const REFRESH_ON_FOCUS = { focusRefresh: true } as const

export function Dashboard() {
  const apps = useApi<Schemas['AppList']>('/api/apps?installed=true', REFRESH_ON_FOCUS)
  const updates = useApi<Schemas['UpdateOut'][]>('/api/updates', REFRESH_ON_FOCUS)
  const certs = useApi<Schemas['CertOut'][]>('/api/certs', REFRESH_ON_FOCUS)
  const schedules = useApi<Schemas['ScheduleOut'][]>('/api/system/schedules', REFRESH_ON_FOCUS)
  const backups = useApi<Schemas['BackupOut'][]>('/api/backups', REFRESH_ON_FOCUS)
  const activity = useApi<Schemas['ActivityList']>(`/api/activity?limit=${ACTIVITY_LIMIT}`, REFRESH_ON_FOCUS)
  const info = useSystemInfo()
  const stats = useHostStats()

  return (
    <div className="stack dashboard">
      <PageHeader title="Dashboard" summary="The host, the apps and whatever is waiting for you." />
      <AttentionPanel />
      <Counters apps={apps} updates={updates} certs={certs} info={info} />
      <ChecklistPanel />
      <ForwardsPanel />
      <HostPanel stats={stats} info={info} />
      <AppsPanel apps={apps} stats={stats} />
      <div className="split">
        <SchedulesPanel schedules={schedules} />
        <BackupsPanel sets={backups} schedules={schedules} />
      </div>
      <ActivityPanel activity={activity} />
    </div>
  )
}
