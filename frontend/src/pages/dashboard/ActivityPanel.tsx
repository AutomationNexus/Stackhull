/* Recent activity: the last ten rows of `/api/activity` and a way to the full, filterable page.
   The same UTC stamp the Activity page prints, so the dashboard and the page never disagree. */
import { Link } from 'react-router'
import type { Schemas } from '../../api/client'
import { Panel } from '../../components/ui/Panel'
import { Table, type Column } from '../../components/ui/Table'
import { when } from './format'
import type { Query } from './query'

const LIMIT = 10

const COLUMNS: Column<Schemas['ActivityItem']>[] = [
  { key: 'ts', label: 'When', render: (i) => when(i.ts) },
  { key: 'action', label: 'Action' },
  { key: 'target', label: 'Target', render: (i) => i.target ?? '' },
  { key: 'actor', label: 'Actor' },
]

export function ActivityPanel({ activity }: { activity: Query<Schemas['ActivityList']> }) {
  const rows = (activity.data?.items ?? []).slice(0, LIMIT)
  return (
    <Panel title="Recent activity" actions={<Link to="/audit">Open audit log</Link>}
      loading={!activity.data && !activity.error}>
      {activity.error && <p role="alert">{activity.error}</p>}
      <Table columns={COLUMNS} rows={rows} rowKey={(i) => String(i.id)} caption="Recent activity"
        empty="No activity yet" />
    </Panel>
  )
}
