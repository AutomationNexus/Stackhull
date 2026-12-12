/* Backups panel: the newest set with its encrypted flag, and when `backups.run` fires next.
   The list already arrives newest first; sorting by `started_at` keeps that true if the API's order
   ever changes. */
import { Link } from 'react-router'
import type { Schemas } from '../../api/client'
import { Badge } from '../../components/ui/Badge'
import { KeyValue } from '../../components/ui/KeyValue'
import { Panel } from '../../components/ui/Panel'
import { bytes, when } from './format'
import type { Query } from './query'

const BACKUPS_RUN = 'backups.run'

export function BackupsPanel({ sets, schedules }: {
  sets: Query<Schemas['BackupOut'][]>
  schedules: Query<Schemas['ScheduleOut'][]>
}) {
  const last = [...(sets.data ?? [])].sort((a, b) => b.started_at.localeCompare(a.started_at))[0]
  const run = (schedules.data ?? []).find((s) => s.name === BACKUPS_RUN)
  return (
    <Panel title="Backups" actions={<Link to="/settings/backups">Open Backups</Link>}
      loading={!sets.data && !sets.error}>
      {sets.error && <p role="alert">{sets.error}</p>}
      {schedules.error && <p role="alert">{schedules.error}</p>}
      {sets.data && !last && <p>No backup set yet.</p>}
      {last && (
        <KeyValue label="Last backup" items={[
          { term: 'Last set', value: last.id },
          { term: 'Status', value: last.status },
          { term: 'Finished', value: when(last.finished_at) },
          { term: 'Size', value: bytes(last.size) },
          {
            term: 'Encryption',
            value: last.encrypted ? 'encrypted' : <Badge tone="warn" dot>unencrypted</Badge>,
          },
        ]} />
      )}
      {schedules.data && <p>{run?.next_run ? `Next run ${when(run.next_run)}.` : 'Backups are not scheduled.'}</p>}
    </Panel>
  )
}
