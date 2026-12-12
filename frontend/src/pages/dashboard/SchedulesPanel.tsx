/* Scheduled tasks: what runs on its own, when, and next. Read-only by design — run-now stays
   an API and CLI action, so this table has no button that acts. */
import type { Schemas } from '../../api/client'
import { Panel } from '../../components/ui/Panel'
import { Table, type Column } from '../../components/ui/Table'
import { trigger, when } from './format'
import type { Query } from './query'

const COLUMNS: Column<Schemas['ScheduleOut']>[] = [
  { key: 'name', label: 'Task' },
  { key: 'trigger', label: 'Trigger', render: (s) => trigger(s.trigger) },
  { key: 'next_run', label: 'Next run', render: (s) => when(s.next_run) },
]

export function SchedulesPanel({ schedules }: { schedules: Query<Schemas['ScheduleOut'][]> }) {
  return (
    <Panel title="Scheduled tasks" loading={!schedules.data && !schedules.error}>
      {schedules.error && <p role="alert">{schedules.error}</p>}
      <Table columns={COLUMNS} rows={schedules.data ?? []} rowKey={(s) => s.name} caption="Scheduled tasks"
        empty="Nothing is scheduled" />
    </Panel>
  )
}
